module n1_arbiter (
    input  logic       clk,
    input  logic       rst_n,
    input  logic [1:0] req,
    input  logic [7:0] token,
    output logic [1:0] grant,
    output logic [7:0] status_bus
);
    logic [7:0] mask_reg;
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            grant <= 2'b00;
            mask_reg <= 8'hFF;
            status_bus <= 8'h00;
        end else begin
            mask_reg <= {mask_reg[6:0], mask_reg[7]};
            if (req[0] && !req[1])
                grant <= 2'b01;
            else if (req[1] && !req[0])
                grant <= 2'b10;
            else if (req == 2'b11)
                grant <= mask_reg[0] ? 2'b01 : 2'b10;
            else
                grant <= 2'b00;
            status_bus <= token ^ mask_reg;
        end
    end
endmodule
